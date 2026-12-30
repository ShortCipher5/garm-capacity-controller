package admission

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Keep these advisory facts out of RecoveryEntryView. That type is also
// persisted with the operator's original authorization and hashed for review.
type RecoveryEvidence struct {
	Reference           string     `json:"reference"`
	ObligationSince     *time.Time `json:"obligation_since,omitempty"`
	InventoryObservedAt *time.Time `json:"inventory_observed_at,omitempty"`
	InventoryStatus     string     `json:"inventory_status"`
	InventoryRequest    string     `json:"inventory_request"`
	Authority           string     `json:"authority"`
	Request             string     `json:"request"`
}

func recoveryEvidence(c OutstandingCharge, candidate RecoveryEntryView, config Config, current bool, at time.Time, lineage string) RecoveryEvidence {
	e := RecoveryEvidence{
		Reference:        fleetHash([]any{"handover-item/v1", lineage, c.Kind, c.ID}),
		Authority:        candidate.Owner,
		Request:          candidate.Reason,
		InventoryStatus:  "unavailable",
		InventoryRequest: "Ask the inventory reconciler for a complete host and provider snapshot after a new barrier.",
	}
	if !c.Since.IsZero() && !c.Since.After(at) {
		e.ObligationSince = &c.Since
	}
	if h, ok := config.Hosts[c.Host]; ok && !h.ObservedAt.IsZero() && !h.ObservedAt.After(at) {
		e.InventoryObservedAt = &h.ObservedAt
		switch {
		case !current:
			e.InventoryStatus = "unusable_after_barrier_or_readiness_loss"
		case !sqliteObservationsFresh(config, at):
			e.InventoryStatus = "expired"
		case !h.Healthy:
			e.InventoryStatus = "unhealthy"
		default:
			e.InventoryStatus = "current_for_inspection_only"
			e.InventoryRequest = "Require another independent inventory barrier before any recovery attempt."
		}
	}
	return e
}

func recoveryPageRevision(tx *sql.Tx, lineage string, v RecoveryView, epoch int64, ready bool, charges []OutstandingCharge) (string, error) {
	var head int64
	if err := tx.QueryRow("SELECT coalesce(max(sequence),0) FROM audit").Scan(&head); err != nil {
		return "", err
	}
	return fleetHash([]any{"recovery-page/v1", lineage, v.Generation, v.Offset, head, epoch, ready, charges, v.Evidence}), nil
}

func recoveryReceipt(tx *sql.Tx, generation uint64, actor, operation string) (*RecoveryJob, error) {
	if ok, err := operatorJournal.check(tx, false); err != nil || !ok {
		return nil, err
	}
	var raw []byte
	err := tx.QueryRow(`SELECT document FROM operator_journal WHERE kind='runner_recovery' AND generation=? AND actor=? AND operation=?`, generation, actor, operation).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	var j RecoveryJob
	if err != nil || json.Unmarshal(raw, &j) != nil || j.Revision != operation {
		return nil, ErrDenied
	}
	return &j, nil
}
