package admission

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// ActiveIssueGuardedDirGrant uses the shared durable grant accounting. The
// allocator can propose one enrolled allocation after observing queue demand;
// only fresh writer-observed custody and stock ownership can commit it.
func (s *SQLiteStore) ActiveIssueGuardedDirGrant(ctx context.Context, env Tier1WriterEnvelope, batch BrokerGrantBatch,
	pin GuardedDirRoute, owner nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease,
	sample nativeidentity.DirHeadroomEvidence, ownership stockidentity.Observation) (BrokerGrant, bool, int64, error) {
	if env.Role != Tier1RoleAllocator || !pin.Valid() || len(batch.Grants) != 1 || !nonZeroDigest(batch.ID) || !validBatchGrantSpecs(batch) {
		return BrokerGrant{}, false, 0, ErrGuardedDirLifecycle
	}
	a, grant := pin.Allocation, batch.Grants[0]
	if grant.Host != a.Host || grant.Authority.PoolID != a.GARMPoolID || grant.Authority.Controller != a.Controller ||
		grant.Resources.Runners != 1 || grant.Resources.Disk <= 0 || grant.Resources.Disk > (1<<50)/(1<<20) ||
		uint64(grant.Resources.Disk)*(1<<20) < a.AllocatedBytes {
		return BrokerGrant{}, false, 0, ErrGuardedDirLifecycle
	}
	raw, digest, err := grantHash(batch)
	if err != nil {
		return BrokerGrant{}, false, 0, err
	}
	env.OpKind, env.ExpectedSequence, env.RequireSequence = "issue_guarded_dir_grant", batch.ExpectedSequence, true
	_, key := pin.keys()
	fresh := func() error {
		now := s.now()
		if _, _, ok := sample.Current(a, now); !ok || !sample.SameCustodyChallenge(lease) || !lease.SignedBy(key) || !lease.PermitsCreate(a, now) {
			return ErrGuardedDirLifecycle
		}
		return nil
	}
	out, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if auth.GrantsPaused || !guardedDirRouteMatches(act, pin, "", &grant.Authority) || initGuardedDirCatalog(tx) != nil || fresh() != nil {
			return nil, ErrGuardedDirLifecycle
		}
		if err := guardedDirOwnerCurrent(tx, s.now(), act, pin, owner); err != nil {
			return nil, err
		}
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return nil, err
		}
		b, err := birthRouteHostBindingTx(tx, a.GARMPoolID, a.Host)
		if err != nil {
			return nil, err
		}
		if b.Sequence != grant.HostBindingSequence || !guardedDirHostMatches(pin, b) {
			return nil, ErrGuardedDirLifecycle
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return nil, err
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return nil, err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return nil, err
		}
		var requiredGeneration uint64
		if act.Spec.ConcurrentDirPools {
			requiredGeneration = auth.Generation
		}
		if err := consumeDirLaneReservation(tx, a, grant.Resources, requiredGeneration); err != nil {
			return nil, err
		}
		charges, err := sqliteAllocationsWithGrants(tx, cfg, reservations, inventory, released)
		if err != nil {
			return nil, err
		}
		available, _, ok := sample.Current(a, s.now())
		if !ok || !meetsDirHeadroom(available, pin.FreeFloor, a.AllocatedBytes, charges.Hosts[a.Host].Disk) {
			return nil, ErrGuardedDirLifecycle
		}
		pools := map[string]activeBrokerPoolEvidence{}
		for _, sc := range act.Spec.Scopes {
			if sc.Authority == grant.Authority && sc.PoolID == a.GARMPoolID {
				pools[sc.PoolID] = activeBrokerPoolEvidence{scope: sc, ownership: ownership}
			}
		}
		grants, err := s.issueBrokerGrantsObservedTx(tx, batch, raw, digest, 100000, nil, "", pools)
		if err != nil {
			return nil, err
		}
		if len(grants) != 1 || grants[0].State != "unused" {
			return nil, ErrGuardedDirLifecycle
		}
		if _, err := tx.Exec("INSERT INTO guarded_dir_grant_links VALUES(?,?,?)", grants[0].ID, a.Digest(), a.RequestKey); err != nil {
			return nil, err
		}
		return json.Marshal(grants[0])
	}, fresh)
	var result BrokerGrant
	if err != nil {
		return result, false, 0, err
	}
	if json.Unmarshal(out, &result) != nil {
		return BrokerGrant{}, false, 0, ErrUncertain
	}
	return result, replay, seq, nil
}

// A successor has its own authenticated private daemon. The original logical
// host binding still participates in broker policy and inventory accounting.
func guardedDirHostMatches(pin GuardedDirRoute, b HostBinding) bool {
	a := pin.Allocation
	return b.Host == a.Host && b.ServerVersion == nativeidentity.DirIncusVersion &&
		(pin.PreviousAllocationSHA != "" || b.ServerKeyFingerprint == a.NativeServerKey &&
			b.OriginFingerprint == a.NativeOrigin && b.ScopeFingerprint == a.NativeScope)
}
