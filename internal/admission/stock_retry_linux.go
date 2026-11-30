package admission

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
)

// StockRetryIdentity comes from independently authenticated GARM instance and
// metadata observations, never the plugin's request body or diagnostic text.
type StockRetryIdentity struct {
	RowID, Source string
	AgentID       int64
}
type stockRetryScope struct {
	Identity  StockRetryIdentity
	Origin    stockProviderOrigin
	Placement PlacementRequest
}
type stockEpoch struct {
	Key        string
	Generation int64
}
type stockAttempt struct {
	Epoch stockEpoch
	Scope stockRetryScope
}
type stockRefusal struct {
	Generation    int64
	Marker, Phase string
	Scope         stockRetryScope
}

var ErrStockRetryFence = errors.New("stock retry epoch unavailable")

type StockNoDispatch struct{ Marker string }

func (StockNoDispatch) Error() string { return "stock placement refused before first dispatch" }

const sqliteStockRetrySchema = `
CREATE TABLE IF NOT EXISTS stock_retry_fences (
 request_key TEXT PRIMARY KEY, generation INTEGER NOT NULL CHECK(generation>0),
 scope TEXT NOT NULL CHECK(length(scope) BETWEEN 1 AND 16384),
 marker TEXT NOT NULL UNIQUE CHECK(length(marker)=64), phase TEXT NOT NULL CHECK(phase IN ('refused','acknowledged','spent'))
) STRICT;
CREATE INDEX IF NOT EXISTS stock_retry_audit_by_key ON audit(request_key,kind)
WHERE kind IN ('stock_no_dispatch_sealed','stock_no_dispatch_acknowledged','stock_no_dispatch_successor_reserved');
CREATE TRIGGER IF NOT EXISTS stock_retry_no_delete BEFORE DELETE ON stock_retry_fences BEGIN SELECT RAISE(ABORT,'permanent retry fence'); END;
CREATE TRIGGER IF NOT EXISTS stock_retry_transition BEFORE UPDATE ON stock_retry_fences
WHEN NEW.request_key!=OLD.request_key OR NEW.scope!=OLD.scope OR NOT (
 (NEW.generation=OLD.generation AND NEW.marker=OLD.marker AND ((OLD.phase='refused' AND NEW.phase='acknowledged') OR (OLD.phase='acknowledged' AND NEW.phase='spent'))) OR
 (OLD.phase='acknowledged' AND NEW.phase='refused' AND NEW.generation=OLD.generation+1 AND NEW.marker!=OLD.marker))
BEGIN SELECT RAISE(ABORT,'invalid retry transition'); END;
CREATE TRIGGER IF NOT EXISTS stock_retry_blocks_reservation BEFORE INSERT ON reservations
WHEN EXISTS(SELECT 1 FROM stock_retry_fences WHERE request_key=NEW.request_key AND phase!='spent')
BEGIN SELECT RAISE(ABORT,'fenced stock create'); END;
CREATE TRIGGER IF NOT EXISTS stock_retry_blocks_rekey BEFORE UPDATE OF request_key ON reservations
WHEN EXISTS(SELECT 1 FROM stock_retry_fences WHERE request_key=NEW.request_key AND phase!='spent')
BEGIN SELECT RAISE(ABORT,'fenced stock create'); END;
PRAGMA user_version=33;`

func (scope stockRetryScope) valid() bool {
	r := scope.Placement
	return routeUUID(scope.Identity.RowID) && bindingFingerprint(scope.Identity.Source) && scope.Identity.AgentID > 0 && validStockOrigin(scope.Origin, r) && len(r.Hosts) > 0 && len(r.Hosts) <= 128 && r.Key == executionKey(r.Execution, r.Pool) && (r.Strategy == "first_fit" || r.Strategy == "least_runners") && validExecution(r.Execution, Request{Key: r.Key, Host: r.Hosts[0], Pool: r.Pool, Resources: r.Resources})
}
func retryScopeJSON(scope stockRetryScope) (string, error) {
	if !scope.valid() {
		return "", ErrStockRetryFence
	}
	raw, e := json.Marshal(scope)
	if e != nil || len(raw) > 16384 {
		return "", ErrStockRetryFence
	}
	return string(raw), nil
}
func readStockRefusal(tx *sql.Tx, key string) (stockRefusal, bool, error) {
	var f stockRefusal
	var raw string
	e := tx.QueryRow("SELECT generation,scope,marker,phase FROM stock_retry_fences WHERE request_key=?", key).Scan(&f.Generation, &raw, &f.Marker, &f.Phase)
	if errors.Is(e, sql.ErrNoRows) {
		// Never reopen a previously sealed key merely because its row is
		// missing. The partial index makes this cheap on fresh placements.
		var history bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE request_key=? AND kind IN ('stock_no_dispatch_sealed','stock_no_dispatch_acknowledged','stock_no_dispatch_successor_reserved'))", key).Scan(&history); err != nil {
			return f, false, err
		}
		if history {
			return f, false, ErrStockRetryFence
		}
		return stockRefusal{}, false, nil
	}
	if e != nil {
		return stockRefusal{}, false, e
	}
	if json.Unmarshal([]byte(raw), &f.Scope) != nil || f.Scope.Placement.Key != key || !bindingFingerprint(f.Marker) || f.Generation <= 0 {
		return stockRefusal{}, false, ErrStockRetryFence
	}
	normalized, e := retryScopeJSON(f.Scope)
	if e != nil || normalized != raw {
		return stockRefusal{}, false, ErrStockRetryFence
	}
	return f, true, nil
}

// CaptureStockRetryEpoch must execute BEFORE the independently authenticated
// instance lookup. An old in-flight Create can never adopt a newly admitted
// epoch after another goroutine has sealed its original epoch.
func (s *SQLiteStore) CaptureStockRetryEpoch(ctx context.Context, key string) (stockEpoch, error) {
	result := stockEpoch{Key: key}
	if !bindingFingerprint(key) {
		return stockEpoch{}, ErrStockRetryFence
	}
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if e := requireOfflineBroker(tx); e != nil {
			return e
		}
		f, ok, e := readStockRefusal(tx, key)
		if e != nil {
			return e
		}
		if ok {
			if f.Phase == "refused" {
				return ErrStockRetryFence
			}
			result.Generation = f.Generation
		}
		return nil
	})
	return result, e
}
func matchStockAttempt(tx *sql.Tx, key string, ticket *stockAttempt) (stockRefusal, bool, error) {
	f, ok, e := readStockRefusal(tx, key)
	if e != nil {
		return f, false, e
	}
	if ticket == nil {
		if ok {
			return f, false, ErrStockRetryFence
		}
		return f, false, nil
	}
	if ticket.Epoch.Key != key || ticket.Scope.Placement.Key != key {
		return f, false, ErrStockRetryFence
	}
	raw, e := retryScopeJSON(ticket.Scope)
	if e != nil {
		return f, false, e
	}
	if !ok {
		if ticket.Epoch.Generation != 0 {
			return f, false, ErrStockRetryFence
		}
		return f, false, nil
	}
	existing, _ := retryScopeJSON(f.Scope)
	if existing != raw || ticket.Epoch.Generation != f.Generation || f.Phase == "refused" {
		return f, false, ErrStockRetryFence
	}
	return f, true, nil
}

// A nonsecret marker can be handed to stock only after a successful commit.
// This method never returns a marker from unknown errors or canceled RPCs.
func (s *SQLiteStore) AwaitObservedStockPlacement(ctx context.Context, r PlacementRequest, a StockProviderAuthority, digest string, epoch stockEpoch, id StockRetryIdentity) (ExecutionPlan, error) {
	ticket := &stockAttempt{epoch, stockRetryScope{id, stockProviderOrigin{a, digest}, r}}
	plan, e := s.waitStockGrant(ctx, r, a, digest, ticket, defaultStockWait, defaultStockPoll)
	var refused noRedeemableStockGrant
	if !errors.As(e, &refused) {
		return plan, e
	}
	return ExecutionPlan{}, s.sealStockRefusal(ctx, ticket)
}
func stockNeverSubmitted(tx *sql.Tx, key, name string) error {
	var conflicts bool
	e := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM execution_plans WHERE request_key=?) OR EXISTS(SELECT 1 FROM reservations WHERE request_key=?)
 OR EXISTS(SELECT 1 FROM dispatches WHERE reservation_key=?) OR EXISTS(SELECT 1 FROM cancellations WHERE request_key=?) OR EXISTS(SELECT 1 FROM releases WHERE request_key=?)
 OR EXISTS(SELECT 1 FROM inventory WHERE reservation_key=? OR resource_id=?)`, key, key, key, key, key, key, name).Scan(&conflicts)
	if e != nil {
		return e
	}
	if conflicts {
		return ErrStockRetryFence
	}
	return nil
}
func (s *SQLiteStore) sealStockRefusal(ctx context.Context, ticket *stockAttempt) error {
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	marker := hex.EncodeToString(nonce[:])
	r := ticket.Scope.Placement
	e := s.transaction(ctx, func(tx *sql.Tx) error {
		if e := requireOfflineBroker(tx); e != nil {
			return e
		}
		prior, exists, e := matchStockAttempt(tx, r.Key, ticket)
		if e != nil {
			return e
		}
		if exists && (prior.Phase != "acknowledged" || prior.Generation == math.MaxInt64) {
			return ErrStockRetryFence
		}
		if e = stockNeverSubmitted(tx, r.Key, r.Execution.Name); e != nil {
			return e
		}
		raw, e := retryScopeJSON(ticket.Scope)
		if e != nil {
			return e
		}
		if exists {
			_, e = tx.Exec("UPDATE stock_retry_fences SET generation=generation+1, phase='refused', marker=? WHERE request_key=?", marker, r.Key)
		} else {
			_, e = tx.Exec("INSERT INTO stock_retry_fences(request_key,generation,scope,marker,phase) VALUES(?,1,?,?,'refused')", r.Key, raw, marker)
		}
		if e != nil {
			return e
		}
		return sqliteAudit(tx, "stock_no_dispatch_sealed", r.Key, s.now())
	})
	if e != nil {
		return e
	}
	return StockNoDispatch{marker}
}

// AcknowledgeStockRefusal is a one-shot, no-mutation provider cleanup. Only the
// authenticated fault on the exact original row can present the marker. No
// capacity is released. Delay the acknowledgment until the original request
// can redeem a real, currently eligible grant, not on every GARM retry tick.
func (s *SQLiteStore) AcknowledgeStockRefusal(ctx context.Context, key string, a StockProviderAuthority, id StockRetryIdentity, marker string) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if e := requireOfflineBroker(tx); e != nil {
			return e
		}
		f, ok, e := readStockRefusal(tx, key)
		if e != nil {
			return e
		}
		if !ok || f.Phase != "refused" || f.Marker != marker || f.Scope.Identity != id || f.Scope.Origin.Authority != a {
			return ErrStockRetryFence
		}
		r := f.Scope.Placement
		if e = stockNeverSubmitted(tx, key, r.Execution.Name); e != nil {
			return e
		}
		config, ready, _, _, e := sqliteMetadata(tx)
		if e != nil {
			return e
		}
		now := s.now()
		if !ready || !sqliteObservationsFresh(config, now) {
			return ErrReconciliation
		}
		reservations, e := sqliteReservations(tx)
		if e != nil {
			return e
		}
		inv, e := sqliteInventory(tx)
		if e != nil {
			return e
		}
		released, e := sqliteReleasedKeys(tx)
		if e != nil {
			return e
		}
		allocated, e := sqliteAllocationsWithGrants(tx, config, reservations, inv, released)
		if e != nil {
			return e
		}
		policy, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		shared, e := readSharedAdmission(tx, policy, allocated)
		if e != nil {
			return e
		}
		if _, e = selectStockGrant(tx, r, a, now, config, allocated, shared); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE stock_retry_fences SET phase='acknowledged' WHERE request_key=?", key); e != nil {
			return e
		}
		return sqliteAudit(tx, "stock_no_dispatch_acknowledged", key, now)
	})
}

// Verify that backup/restore cannot discard a live negative fence or restore
// a fence whose audit history does not agree with its epoch and phase.
func sqliteCheckStockRetries(ctx context.Context, s *SQLiteStore) error {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		var missing bool
		if e := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit a LEFT JOIN stock_retry_fences f USING(request_key) WHERE a.kind IN ('stock_no_dispatch_sealed','stock_no_dispatch_acknowledged','stock_no_dispatch_successor_reserved') AND f.request_key IS NULL)`).Scan(&missing); e != nil {
			return e
		}
		if missing {
			return ErrStockRetryFence
		}
		rows, e := tx.Query("SELECT request_key FROM stock_retry_fences")
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if e = rows.Scan(&k); e != nil {
				return e
			}
			f, ok, e := readStockRefusal(tx, k)
			if e != nil {
				return e
			}
			if !ok {
				return ErrStockRetryFence
			}
			var seals, acks, spends int64
			if e = tx.QueryRow(`SELECT count(*) FILTER (WHERE kind='stock_no_dispatch_sealed'),count(*) FILTER(WHERE kind='stock_no_dispatch_acknowledged'),count(*) FILTER(WHERE kind='stock_no_dispatch_successor_reserved') FROM audit WHERE request_key=? AND kind IN ('stock_no_dispatch_sealed','stock_no_dispatch_acknowledged','stock_no_dispatch_successor_reserved')`, k).Scan(&seals, &acks, &spends); e != nil {
				return e
			}
			wantACK := f.Generation
			if f.Phase == "refused" {
				wantACK--
			}
			if seals != f.Generation || acks != wantACK {
				return ErrStockRetryFence
			}
			if f.Phase == "spent" {
				if spends != 1 {
					return ErrStockRetryFence
				}
				p, e := executionPlanRecord(tx, k)
				if e != nil {
					return e
				}
				if e = checkStockProviderOrigin(tx, p, &f.Scope.Origin); e != nil {
					return e
				}
			} else if spends != 0 {
				return ErrStockRetryFence
			}
			// A later inventory observation may legitimately see a conflicting
			// instance. Retain that evidence; it blocks ACK and reservation on use.
		}
		return rows.Err()
	})
}
