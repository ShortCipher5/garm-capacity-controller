package admission

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// noRedeemableStockGrant is returned only by grant selection after the fresh
// request passed the ledger's pre-allocation checks and no grant could be
// redeemed. ErrBrokerGrant alone is deliberately NOT retryable.
type noRedeemableStockGrant struct{ sequence int64 }

func (noRedeemableStockGrant) Error() string { return ErrBrokerGrant.Error() }
func (noRedeemableStockGrant) Unwrap() error { return ErrBrokerGrant }

func stockGrantWatermark(tx *sql.Tx) (int64, error) {
	var sequence int64
	err := tx.QueryRow("SELECT COALESCE(MAX(sequence), 0) FROM broker_grant_batches").Scan(&sequence)
	return sequence, err
}

const maxStockWaiters = 8
const defaultStockWait = 8 * time.Second
const defaultStockPoll = 500 * time.Millisecond

// AwaitStockProviderPlacement bridges a short race between a stock Create and
// issuance of its grant. Wait only before the FIRST dispatch. The watermark is
// a wake-up hint, never authority: every contender must redeem through the
// original atomic admission transaction. No background worker survives the
// caller. Persistent saturation fails closed; this is not a cleanup receipt.
func (s *SQLiteStore) AwaitStockProviderPlacement(ctx context.Context, r PlacementRequest, a StockProviderAuthority, digest string) (ExecutionPlan, error) {
	return s.awaitStockProviderPlacement(ctx, r, a, digest, defaultStockWait, defaultStockPoll)
}

func (s *SQLiteStore) awaitStockProviderPlacement(ctx context.Context, r PlacementRequest, a StockProviderAuthority, digest string, budget, poll time.Duration) (ExecutionPlan, error) {
	return s.waitStockGrant(ctx, r, a, digest, nil, budget, poll)
}
func (s *SQLiteStore) waitStockGrant(ctx context.Context, r PlacementRequest, a StockProviderAuthority, digest string, ticket *stockAttempt, budget, poll time.Duration) (ExecutionPlan, error) {
	origin := stockProviderOrigin{a, digest}
	if !validStockOrigin(origin, r) {
		return ExecutionPlan{}, ErrStockProviderOrigin
	}
	plan, err := s.admitPlacementAttempt(ctx, r, &origin, ticket)
	var refusal noRedeemableStockGrant
	if !errors.As(err, &refusal) || budget <= 0 || poll <= 0 {
		return plan, err
	}
	// Leave headroom in the stock RPC's 64 in-flight slots. No grant, lock
	// or DB connection is held while sleeping.
	if s.stockWaiters.Add(1) > maxStockWaiters {
		s.stockWaiters.Add(-1)
		return ExecutionPlan{}, err
	}
	defer s.stockWaiters.Add(-1)
	wait, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for retries := 0; retries < 3; {
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return ExecutionPlan{}, ctx.Err()
			}
			return ExecutionPlan{}, err
		case <-ticker.C:
		}
		var sequence int64
		readErr := s.readTransaction(wait, func(tx *sql.Tx) error {
			var e error
			sequence, e = stockGrantWatermark(tx)
			return e
		})
		// A query overlapping the local deadline may return ErrTxDone rather
		// than context.DeadlineExceeded. It was only a read, never a charge.
		if wait.Err() != nil {
			if ctx.Err() != nil {
				return ExecutionPlan{}, ctx.Err()
			}
			return ExecutionPlan{}, err
		}
		if readErr != nil {
			return ExecutionPlan{}, readErr
		}
		if sequence < refusal.sequence {
			return ExecutionPlan{}, ErrUncertain
		}
		if sequence == refusal.sequence {
			continue // read-only polling does not invalidate broker snapshots
		}
		retries++
		// The time budget bounds waiting, not a writer's commit. Once a batch
		// appears, use the caller's original context for normal admission.
		plan, err = s.admitPlacementAttempt(ctx, r, &origin, ticket)
		if !errors.As(err, &refusal) {
			return plan, err
		}
	}
	return ExecutionPlan{}, err
}
