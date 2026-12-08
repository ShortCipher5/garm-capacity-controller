//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type GuardedDirProviderCreateState string

const (
	GuardedDirProviderCreateAbsent  GuardedDirProviderCreateState = "absent"
	GuardedDirProviderCreateHeld    GuardedDirProviderCreateState = "held"
	GuardedDirProviderCreateStopped GuardedDirProviderCreateState = "stopped"
)

// ReadGuardedDirProviderCreate classifies the exact historical stock command.
// Its answer is diagnostic and cannot serve as a running instance or a retry
// permit. This read remains available when dir dispatch is detached.
func (s *SQLiteStore) ReadGuardedDirProviderCreate(ctx context.Context, generation uint64, gatewayLeaf string,
	subject Tier1GatewayCreateIdentity) (GuardedDirProviderCreateState, error) {
	if !s.ActiveTier1WriterBound() || ctx == nil || subject.digest() == "" ||
		Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName) == "" {
		return "", ErrGuardedDirLifecycle
	}
	key := evidenceDigest([]byte(subject.Authority.Controller + "\x00" + subject.Authority.PoolID + "\x00" + subject.RunnerName))
	out := GuardedDirProviderCreateAbsent
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || tier1GatewayCreateAuthorized(act, auth,
			Tier1WriterEnvelope{Generation: generation, CallerFingerprint: gatewayLeaf}, subject) != nil ||
			!act.Spec.GuardsDirPool(subject.Authority.PoolID) {
			return ErrGuardedDirLifecycle
		}
		var installed bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_stock_origins' AND type='table')").Scan(&installed); err != nil || !installed {
			return err
		}
		var raw, allocationSHA string
		err = tx.QueryRow("SELECT c.payload,c.allocation_sha FROM guarded_dir_charges c JOIN guarded_dir_stock_origins o ON o.request_key=c.request_key WHERE c.request_key=?", key).
			Scan(&raw, &allocationSHA)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		var allocation nativeidentity.DirAllocation
		if err != nil || json.Unmarshal([]byte(raw), &allocation) != nil || !allocation.Staged() ||
			allocation.Digest() != allocationSHA || allocation.Controller != subject.Authority.Controller ||
			allocation.GARMPoolID != subject.Authority.PoolID || !slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool {
			return sc.Authority == subject.Authority && sc.StorageBackend == nativeidentity.DirStorageBackend &&
				sc.RepositoryID == allocation.RepositoryID && sc.GroupID == allocation.GroupID && sc.Host == allocation.Host
		}) {
			return ErrGuardedDirLifecycle
		}
		stock, err := readDirStockOrigin(tx, key, allocation)
		if err != nil || stock.Authority != subject.Authority || stock.CommandDigest != subject.StockCommandDigest ||
			stock.Runner.Name != subject.RunnerName {
			return ErrGuardedDirLifecycle
		}
		out = GuardedDirProviderCreateHeld
		var started nativeidentity.DirIncarnation
		if readDirEvent(tx, key, "started", &started) == nil {
			return nil
		}
		var pre nativeidentity.DirPreStart
		parent, create := dirOriginalCreateClaims(stock)
		if readDirEvent(tx, key, "pre_start", &pre) == nil && pre.Valid() && pre.Allocation == allocation &&
			pre.NativeName == subject.RunnerName && pre.ParentClaim == parent && pre.CreateClaim == create {
			out = GuardedDirProviderCreateStopped
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}
