//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrTier1PlacementPressureHeld        = errors.New("new stock placements held for sustained host pressure")
	ErrTier1PlacementPressureUnavailable = errors.New("fresh authenticated pressure clearance unavailable for the new stock placement")
)

// Tier1PlacementPressure is process-local evidence read by the installed
// writer from its pinned observer outside the ledger transaction. It is not
// accepted from the gateway or allocator RPC. Configuration pins the
// observer epoch and roster before a clearance is built.
type Tier1PlacementPressure struct {
	Lineage, Host               string
	Generation                  uint64
	DomainBinding, PoolRevision int64
	Observed, Issued, Expires   time.Time
	Held                        bool
}

func checkTier1PlacementPressureTx(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, authority StockProviderAuthority, now time.Time, proofs []*Tier1PlacementPressure) error {
	if len(proofs) == 0 {
		return nil // Feature unconfigured.
	}
	if len(proofs) != 1 || proofs[0] == nil {
		return ErrTier1PlacementPressureUnavailable
	}
	p := proofs[0]
	if p.Lineage != act.Spec.LineageID || p.Generation != auth.Generation || p.DomainBinding <= 0 || p.PoolRevision <= 0 ||
		p.Issued.IsZero() || now.Before(p.Issued) || !now.Before(p.Expires) || p.Expires.Sub(p.Issued) > 5*time.Second {
		return ErrTier1PlacementPressureUnavailable
	}
	var scope Tier1ScopePin
	for _, c := range act.Spec.Scopes {
		if c.Authority == authority {
			scope = c
			break
		}
	}
	if scope.Host == "" || scope.Host != p.Host || scope.PoolID != authority.PoolID {
		return ErrTier1PlacementPressureUnavailable
	}
	var owner Tier1OwnerIdentityPin
	for _, c := range act.Spec.Owners {
		if c.Host == scope.Host {
			owner = c
			break
		}
	}
	if owner.DomainBindingSequence != p.DomainBinding {
		return ErrTier1PlacementPressureUnavailable
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	profile, found := profiles[authority.PoolID]
	if !found || profile.Sequence != p.PoolRevision || profile.Authority != authority || profile.Repository != scope.RepositoryID ||
		len(profile.Domains) != 1 {
		return ErrTier1PlacementPressureUnavailable
	}
	domain := profile.Domains[0]
	live, err := nativeOwnerEpochRecordTx(tx, p.DomainBinding)
	if err != nil || domain.Host != p.Host || domain.Sequence != p.DomainBinding || domain.DomainID != owner.DomainID ||
		domain.PolicyDigest != owner.PolicyDigest || live.HostBindingSequence != domain.HostBindingSequence ||
		live.OwnerClientLeaf != owner.OwnerClientLeaf || live.OwnerServerLeaf != owner.OwnerServerLeaf {
		return ErrTier1PlacementPressureUnavailable
	}
	host, err := scanHostBinding(tx.QueryRow(`SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at
 FROM host_bindings WHERE host=?`, p.Host).Scan)
	if err != nil || host.Sequence != domain.HostBindingSequence {
		return ErrTier1PlacementPressureUnavailable
	}
	if p.Held {
		return ErrTier1PlacementPressureHeld
	}
	if p.Observed.IsZero() || p.Observed.After(p.Issued) || !now.Before(p.Observed.Add(30*time.Second)) ||
		p.Expires.After(p.Observed.Add(30*time.Second)) {
		return ErrTier1PlacementPressureUnavailable
	}
	return nil
}

// Tier1PressureOperationSeen is only an internal read optimization. The
// normal write transaction still authorizes the original envelope and
// recovers its exact state; absent pressure evidence cannot authorize fresh
// work even when this observation races.
func (s *SQLiteStore) Tier1PressureOperationSeen(ctx context.Context, opID string) bool {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || !nonZeroDigest(opID) {
		return false
	}
	var seen bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM tier1_writer_operations WHERE operation_id=?)", opID).Scan(&seen)
	})
	return err == nil && seen
}
