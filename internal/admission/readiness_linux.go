package admission

import (
	"context"
	"database/sql"
	"time"
)

// ReaderEvidence is a lossy diagnostic summary. It deliberately lacks the
// fence, originals and stock identities needed to replay reconciliation.
type ReaderEvidence struct {
	Epoch    int64
	At       time.Time
	Complete bool
	Boots    map[string]string
	Times    map[string]time.Time
}
type ReadinessLedger struct {
	At            time.Time
	Generation    uint64
	Head, Epoch   int64
	Config        Config
	Policy        int64
	Hold          string
	Ready, Paused bool
	Bindings      map[string]HostBinding
	Expected      map[string]string
	Scopes        []FleetScopeRow
	Outstanding   OutstandingView
	Maintenance   MaintenanceRecord
}

func (s *SQLiteStore) Readiness(ctx context.Context) (v ReadinessLedger, err error) {
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil {
			return e
		}
		v.At = s.now()
		v.Generation, v.Paused = auth.Generation, auth.GrantsPaused
		if e = tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&v.Head); e != nil {
			return e
		}
		if v.Config, v.Ready, v.Epoch, _, e = sqliteMetadata(tx); e != nil {
			return e
		}
		if v.Hold, e = guardedInventoryHold(tx); e != nil {
			return e
		}
		if v.Bindings, e = sqliteHostBindings(tx, v.Config); e != nil {
			return e
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		v.Policy = p.Revision
		scopes, e := fleetScopesTx(tx, act, auth, p, v.At)
		if e != nil {
			return e
		}
		v.Scopes = scopes.Scopes
		v.Expected = map[string]string{}
		for _, scope := range guardedInventoryScopes(act.Spec) {
			if scope.boot != "" {
				v.Expected[scope.Host] = scope.boot
			}
		}
		v.Outstanding.ObservedAt = v.At
		if v.Outstanding.Rows, e = outstandingRows(tx, &v.Outstanding); e != nil {
			return e
		}
		v.Maintenance, e = latestMaintenance(tx)
		return e
	})
	return
}
