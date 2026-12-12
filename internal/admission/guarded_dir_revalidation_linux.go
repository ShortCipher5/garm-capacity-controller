//go:build linux

package admission

import (
	"database/sql"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// GuardedDirGrantRevalidation contains private writer observations. The gateway
// wire protocol cannot supply any of these fields.
type GuardedDirGrantRevalidation struct {
	Queued    func(DirLaneReservation, GuardedDirStockOrigin, time.Time, time.Duration) bool
	Ownership stockidentity.Observation
	Lease     nativeidentity.DirCustodyLease
	Headroom  nativeidentity.DirHeadroomEvidence
	Pressure  []*Tier1PlacementPressure
}

func (s *SQLiteStore) revalidateStagedGrant(tx *sql.Tx, env Tier1WriterEnvelope, act Tier1ActivationRecord, auth Tier1WriterAuthorityState,
	origin stockProviderOrigin, request PlacementRequest, stock GuardedDirStockOrigin, pin GuardedDirRoute, grantID string, proof GuardedDirGrantRevalidation) error {
	a := pin.Allocation
	lane, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", a.RequestKey))
	if err != nil || !lane.Valid() || lane.State != "consumed" || lane.Generation != env.Generation || lane.Host != a.Host ||
		lane.Pool != request.Pool || lane.GroupID != a.GroupID || lane.Controller != a.Controller || proof.Queued == nil {
		return ErrGuardedDirLifecycle
	}
	// Every dispatch, start or retirement is tied to the permanent charge.
	// Only an unused original grant with no such history can be revalidated.
	var eligible bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM broker_grants WHERE grant_id=? AND state='unused' AND request_key IS NULL)
 AND NOT EXISTS(SELECT 1 FROM guarded_dir_charges WHERE request_key=? OR allocation_id=? OR allocation_sha=?)`,
		grantID, stock.RequestKey, a.ID, a.Digest()).Scan(&eligible)
	if err != nil || !eligible {
		return ErrBrokerGrant
	}
	config, ready, _, _, err := sqliteMetadata(tx)
	if err != nil || !ready {
		return ErrReconciliation
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	p := profiles[request.Pool]
	facts := proof.Ownership.Facts()
	if !proof.Ownership.Valid() || proof.Ownership.ControllerID() != a.Controller || proof.Ownership.SourceIdentity() != stock.StockSource ||
		facts.Repository != a.RepositoryID || facts.Pool != request.Pool || facts.Provider != origin.Authority.ProviderName || facts.Fingerprint() != p.PoolFingerprint {
		return ErrBrokerGrant
	}
	fresh := func() bool {
		now := s.now()
		age := min(15*time.Second, config.MaxObservationAge)
		at := proof.Ownership.ObservedAt()
		_, _, current := proof.Headroom.Current(a, now)
		return current && proof.Lease.PermitsCreate(a, now) && !at.After(now) && now.Before(at.Add(age)) &&
			sqliteObservationsFresh(config, now) && proof.Queued(lane, stock, now, age)
	}
	if !fresh() {
		return ErrBrokerGrant
	}
	if err := checkTier1PlacementPressureTx(tx, act, auth, origin.Authority, s.now, proof.Pressure); err != nil {
		return err
	}
	// The audit record, exact pending identity and eligibility checks all
	// commit together. A refusal rolls back the revalidation sequence.
	if err := sqliteAudit(tx, "dir_staged_grant_revalidated", grantID, s.now()); err != nil {
		return err
	}
	guard := placementGuard{validationOnly: true, dirAllocationKey: a.RequestKey, pendingDirGrantID: grantID,
		check: s.guardedDirPlacementGuard(tx, pin, proof.Lease, proof.Headroom)}
	plan, denied, err := s.admitPlacementTx(tx, request, &origin, guard)
	if err != nil {
		return err
	}
	if denied != nil {
		return denied
	}
	if plan.Replay || plan.Request.Host != a.Host || !fresh() {
		return ErrBrokerGrant
	}
	return checkTier1PlacementPressureFresh(s.now(), proof.Pressure)
}
