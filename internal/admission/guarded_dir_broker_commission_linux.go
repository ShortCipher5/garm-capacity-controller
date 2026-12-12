//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

const dirBrokerCommissionAudit = "dir_broker_commission_recorded"

const dirBrokerCommissionsTable = `CREATE TABLE guarded_dir_broker_commissions (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_charges(request_key),
 runner_id INTEGER NOT NULL CHECK(runner_id>0),
 broker_id TEXT NOT NULL CHECK(length(broker_id)=64),
 ca_sha256 TEXT NOT NULL CHECK(length(ca_sha256)=64),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=16384),
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64)
) STRICT`

func checkDirBrokerCommissions(tx *sql.Tx, create bool) error {
	schema := [][2]string{
		{"guarded_dir_broker_commissions", dirBrokerCommissionsTable},
		{"dir_broker_commission_no_update", "CREATE TRIGGER dir_broker_commission_no_update BEFORE UPDATE ON guarded_dir_broker_commissions BEGIN SELECT RAISE(ABORT,'dir broker commission immutable'); END"},
		{"dir_broker_commission_no_delete", "CREATE TRIGGER dir_broker_commission_no_delete BEFORE DELETE ON guarded_dir_broker_commissions BEGIN SELECT RAISE(ABORT,'dir broker commission permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_broker_commissions' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if create && count == 0 {
		for _, item := range schema {
			if _, err := tx.Exec(item[1]); err != nil {
				return err
			}
		}
	} else if count != len(schema) {
		return ErrGuardedDirLifecycle
	}
	for _, item := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_broker_commissions'", item[0]).Scan(&exact) != nil || exact != item[1] {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

// Tier1GuardedDirCommissionOperationID derives the deterministic 64-hex
// idempotency key for persisting the broker commissioning handoff BEFORE START.
func Tier1GuardedDirCommissionOperationID(authority StockProviderAuthority, runnerName string) string {
	base := Tier1GatewayCreateOperationID(authority, runnerName)
	if base == "" {
		return ""
	}
	return evidenceDigest([]byte("dir-broker-commission/v1\x00" + base))
}

// RecordGuardedDirBrokerCommission durably persists the broker-signed
// commissioning handoff (bound to exact numeric GitHub runner ID, broker ID,
// and per-runner CA SHA-256) in a single BEGIN IMMEDIATE transaction BEFORE
// START. Immutable triggers prevent modification or erasure.
func (s *SQLiteStore) RecordGuardedDirBrokerCommission(ctx context.Context, env Tier1WriterEnvelope,
	pin GuardedDirRoute, authority StockProviderAuthority, runnerID int64, brokerID, caSHA256 string,
	receipt json.RawMessage) (bool, int64, error) {
	if env.Role != Tier1RoleGateway || !pin.Valid() || !pin.Allocation.Staged() ||
		runnerID <= 0 || !nonZeroDigest(brokerID) || !nonZeroDigest(caSHA256) ||
		len(receipt) == 0 || len(receipt) > 16384 {
		return false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "record_guarded_dir_broker_commission"
	env.RequestDigest = evidenceDigest(receipt)
	_, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !guardedDirRouteMatches(act, pin, "", &authority) {
			return nil, ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, auth.Generation)
		if err != nil {
			return nil, err
		}
		if _, err := releaseRecord(tx, req.Key); !errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGuardedDirLifecycle
		}
		stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
		if err != nil || stock.Runner.RunnerID != runnerID {
			return nil, ErrGuardedDirLifecycle
		}
		if err := checkDirBrokerCommissions(tx, true); err != nil {
			return nil, err
		}
		digest := evidenceDigest(receipt)
		res, err := tx.Exec(
			"INSERT INTO guarded_dir_broker_commissions VALUES(?,?,?,?,?,?) ON CONFLICT(request_key) DO NOTHING",
			req.Key, runnerID, brokerID, caSHA256, string(receipt), digest,
		)
		if err != nil {
			return nil, err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if rows == 0 {
			var existingRunner int64
			var existingBroker, existingCA, existingPayload, existingDigest string
			if tx.QueryRow(
				"SELECT runner_id,broker_id,ca_sha256,payload,payload_sha FROM guarded_dir_broker_commissions WHERE request_key=?",
				req.Key,
			).Scan(&existingRunner, &existingBroker, &existingCA, &existingPayload, &existingDigest) != nil ||
				existingRunner != runnerID || existingBroker != brokerID || existingCA != caSHA256 ||
				existingPayload != string(receipt) || existingDigest != digest {
				return nil, ErrGuardedDirLifecycle
			}
			return []byte("{}"), nil
		}
		return []byte("{}"), sqliteAudit(tx, dirBrokerCommissionAudit, req.Key, s.now())
	})
	return replay, seq, err
}

// ReadGuardedDirBrokerCommission returns the immutable persisted broker
// commissioning receipt for an active guarded-dir charge.
func (s *SQLiteStore) ReadGuardedDirBrokerCommission(ctx context.Context, pin GuardedDirRoute, generation uint64) (json.RawMessage, error) {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return nil, ErrGuardedDirLifecycle
	}
	var raw string
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		_, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || checkDirBrokerCommissions(tx, false) != nil {
			return ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, generation)
		if err != nil {
			return err
		}
		var digest string
		if tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_broker_commissions WHERE request_key=?", req.Key).Scan(&raw, &digest) != nil ||
			evidenceDigest([]byte(raw)) != digest {
			return ErrGuardedDirLifecycle
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}
