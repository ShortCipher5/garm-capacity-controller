//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

var ErrStockDeleteHistory = errors.New("exact offline original stock delete history with retained charge unavailable")

// OfflineStockDeleteHistory describes an immutable native owner terminal record
// and the original reservation still charged in the same offline SQLite snapshot.
// It is not physical absence, a stock provider ACK, a current writer fence, or a
// consumable turnover receipt. RetainedReservation is the original charge only,
// never a shared-cap total or a claim about other inventory.
type OfflineStockDeleteHistory struct {
	TerminalOutcome     string
	OutcomeObservedAt   time.Time
	RetainedReservation Resources
}

// LookupOfflineStockDeleteHistory reads only existing records for a scoped
// original CREATE handle. The authority must be the independently selected
// original CREATE scope, not taken from a DELETE payload or handle. Missing or
// conflicting facts refuse rather than treating absence as success. No live or
// restored archive ledger, host reads, or runtime behavior are enabled.
func (s *SQLiteStore) LookupOfflineStockDeleteHistory(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (OfflineStockDeleteHistory, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.RuntimeLineageBound() || handle.String() == "" {
		return OfflineStockDeleteHistory{}, ErrStockDeleteHistory
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if !time.Now().Before(deadline) {
		return OfflineStockDeleteHistory{}, ErrStockDeleteHistory
	}
	var out OfflineStockDeleteHistory
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if requireOfflineBroker(tx) != nil {
			return ErrStockDeleteHistory
		}
		history, err := stockCreateHandleRecord(tx, authority, handle)
		if err != nil {
			return ErrStockDeleteHistory
		}
		intent, _, err := nativeRetirementIntent(tx, history.PermitID)
		if err != nil || intent.PermitID != history.PermitID || intent.RequestKey != history.RequestKey ||
			intent.DomainID != history.DomainID || intent.NativeName != history.NativeName ||
			intent.ResourceID != history.ResourceID || intent.StartOperationID != history.StartOperationID ||
			intent.RequestedAt.Before(history.RecordedAt) {
			return ErrStockDeleteHistory
		}
		claim, err := nativeRetirementClaimByStep(tx, history.PermitID, NativeRetireDelete)
		if err != nil {
			return ErrStockDeleteHistory
		}
		var terminal NativeRetirementReceipt
		for _, outcome := range []string{"accepted", "failed", "succeeded", "unknown"} {
			candidate, err := nativeRetirementReceipt(tx, claim.ID, outcome)
			if errors.Is(err, sql.ErrNoRows) {
				// A missing receipt is not evidence of an effect. In particular,
				// unknown can legitimately precede acceptance, but not when
				// the audit records an accepted receipt absent from this view.
				var recorded bool
				if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit
WHERE kind='native_retirement_recorded' AND request_key=?)`, claim.ID+":"+outcome).Scan(&recorded) != nil || recorded {
					return ErrStockDeleteHistory
				}
				continue
			}
			if err != nil || candidate.ObservedAt.IsZero() {
				return ErrStockDeleteHistory
			}
			if outcome == "accepted" {
				continue
			}
			if !terminal.ObservedAt.IsZero() {
				return ErrStockDeleteHistory
			}
			terminal = candidate
		}
		if terminal.ObservedAt.IsZero() {
			return ErrStockDeleteHistory
		}

		plan, err := executionPlanRecord(tx, history.RequestKey)
		if err != nil || plan.Request.Host != history.Host || plan.Request.Pool != authority.PoolID {
			return ErrStockDeleteHistory
		}
		// An allocation cannot be described as accounting against a pool or
		// host that the current snapshot itself cannot account for.
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return ErrStockDeleteHistory
		}
		_, hostPresent := cfg.Hosts[history.Host]
		_, poolPresent := cfg.Pools[authority.PoolID]
		if !hostPresent || !poolPresent {
			return ErrStockDeleteHistory
		}
		var charge Request
		var state, createdRaw string
		err = tx.QueryRowContext(ctx, `SELECT r.request_key,r.pool,r.host,r.cpu,r.ram,r.disk,r.runners,r.state,r.created_at
FROM reservations r WHERE r.request_key=?
AND NOT EXISTS(SELECT 1 FROM releases WHERE request_key=r.request_key)
AND NOT EXISTS(SELECT 1 FROM cancellations WHERE request_key=r.request_key)`, history.RequestKey).
			Scan(&charge.Key, &charge.Pool, &charge.Host, &charge.Resources.CPU, &charge.Resources.RAM,
				&charge.Resources.Disk, &charge.Resources.Runners, &state, &createdRaw)
		createdAt, timeErr := time.Parse(time.RFC3339Nano, createdRaw)
		if err != nil || charge != plan.Request || !validState(state) || timeErr != nil ||
			createdAt.IsZero() || createdAt.After(history.RecordedAt) || terminal.ObservedAt.After(s.now()) {
			return ErrStockDeleteHistory
		}
		out = OfflineStockDeleteHistory{TerminalOutcome: terminal.Record.Outcome,
			OutcomeObservedAt: terminal.ObservedAt, RetainedReservation: charge.Resources}
		return nil
	})
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return OfflineStockDeleteHistory{}, ErrStockDeleteHistory
	}
	return out, nil
}
