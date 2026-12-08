//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"
)

const (
	stockAdmissionCheckpointFormat     = "stock-original-admission-checkpoint/v1"
	stockAdmissionCheckpointVersion    = 32
	stockAdmissionCheckpointAuditLimit = 250000
	stockAdmissionCheckpointBudget     = 2 * time.Second
)

var errStockAdmissionCheckpoint = errors.New("original stock admission checkpoint unavailable")

// stockAdmissionCheckpointScope is selected independently of the source read.
// None of these fields is received from a runner or a provider request.
type stockAdmissionCheckpointScope struct {
	LineageFingerprint   string
	Role                 string
	Authority            StockProviderAuthority
	PermitID, RequestKey string
}

// The projection returns only a commitment. It is neither a complete ledger
// digest nor a fence, a signed checkpoint, a provider acknowledgement, a
// retirement decision, or evidence against rollback of the same active file.
type stockAdmissionCheckpointProjection struct {
	Format                                                         string
	Application, Version                                           int
	Scope                                                          stockAdmissionCheckpointScope
	Original                                                       StockCreateHandleRecord
	Envelope, Origin, Runner, Bootstrap                            string
	CreateAccepted, CreateSucceeded, StartAccepted, StartSucceeded string
	OriginalEpoch, CurrentEpoch, ConfirmationSequence              int64
	Ready                                                          bool
	Charge                                                         Request
	ChargeState, ChargeCreatedAt                                   string
}

func stockAdmissionCheckpointLineage(id string) string {
	sum := sha256.Sum256([]byte("provider-profile-lineage/v1\x00" + id))
	return hex.EncodeToString(sum[:])
}

// readStockAdmissionCheckpoint reads exactly one confirmed, still-charged
// original on the current v32 schema. The native stock runtime remains held;
// the ordinary ledger openers and writers do not call this helper.
func readStockAdmissionCheckpoint(parent context.Context, s *SQLiteStore, scope stockAdmissionCheckpointScope) ([32]byte, error) {
	failure := func() ([32]byte, error) { return [32]byte{}, errStockAdmissionCheckpoint }
	permit, err := hex.DecodeString(scope.PermitID)
	if parent == nil || parent.Err() != nil || s == nil || s.runtimeFile == nil ||
		len(scope.PermitID) != 32 || err != nil || hex.EncodeToString(permit) != scope.PermitID ||
		!bindingFingerprint(scope.RequestKey) || !bindingFingerprint(scope.LineageFingerprint) ||
		!bindingName(scope.Authority.Controller) || !bindingName(scope.Authority.PoolID) ||
		!bindingName(scope.Authority.ProviderName) || !bindingFingerprint(scope.Authority.ClientFingerprint) {
		return failure()
	}
	if s.RuntimeLineageBound() {
		if scope.Role != "active" || scope.LineageFingerprint != s.RuntimeLineageFingerprint() {
			return failure()
		}
	} else if scope.Role != "offline" {
		return failure()
	}
	sameFile := func() bool {
		info, err := os.Lstat(s.path)
		return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && os.SameFile(info, s.runtimeFile)
	}
	ctx, cancel := context.WithTimeout(parent, stockAdmissionCheckpointBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	active := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
	if !sameFile() || !active() {
		return failure()
	}
	var out [32]byte
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !active() {
			return errStockAdmissionCheckpoint
		}
		p, err := projectStockAdmissionCheckpoint(ctx, tx, scope)
		if err != nil || !active() {
			return errStockAdmissionCheckpoint
		}
		raw, err := json.Marshal(p)
		if err != nil || len(raw) > 8192 {
			return errStockAdmissionCheckpoint
		}
		out = sha256.Sum256(append([]byte(stockAdmissionCheckpointFormat+"\x00"), raw...))
		return nil
	})
	if err != nil || !sameFile() || !active() {
		return failure()
	}
	return out, nil
}

func projectStockAdmissionCheckpoint(ctx context.Context, tx *sql.Tx, scope stockAdmissionCheckpointScope) (stockAdmissionCheckpointProjection, error) {
	refuse := func() (stockAdmissionCheckpointProjection, error) {
		return stockAdmissionCheckpointProjection{}, errStockAdmissionCheckpoint
	}
	q := func(query string, args ...any) *sql.Row { return tx.QueryRowContext(ctx, query, args...) }
	p := stockAdmissionCheckpointProjection{Format: stockAdmissionCheckpointFormat, Scope: scope}
	var queryOnly int
	var lineage, role string
	if q("PRAGMA query_only").Scan(&queryOnly) != nil || queryOnly != 1 ||
		q("PRAGMA application_id").Scan(&p.Application) != nil || p.Application != 0x47434331 ||
		q("PRAGMA user_version").Scan(&p.Version) != nil || p.Version != stockAdmissionCheckpointVersion ||
		q("SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &role) != nil ||
		!bindingFingerprint(lineage) || role != scope.Role || stockAdmissionCheckpointLineage(lineage) != scope.LineageFingerprint {
		return refuse()
	}
	// Bound key/kind audit scans with the unique integer primary-key range.
	var firstAudit, lastAudit int64
	if q("SELECT COALESCE(MIN(sequence),0) FROM audit").Scan(&firstAudit) != nil || firstAudit <= 0 ||
		q("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&lastAudit) != nil || lastAudit > stockAdmissionCheckpointAuditLimit {
		return refuse()
	}
	var err error
	p.Original, err = originalStockCreate(tx, scope.PermitID, scope.RequestKey, scope.Authority)
	if err != nil || ctx.Err() != nil {
		return refuse()
	}
	env, envelope, err := nativeEnvelopeRecord(tx, scope.PermitID)
	if err != nil {
		return refuse()
	}
	p.Envelope, p.OriginalEpoch = envelope, env.ReconciliationEpoch
	if q("SELECT ready,epoch FROM metadata WHERE id=1").Scan(&p.Ready, &p.CurrentEpoch) != nil || p.CurrentEpoch < p.OriginalEpoch {
		return refuse()
	}
	if q(`SELECT request_key,pool,host,cpu,ram,disk,runners,state,created_at
FROM reservations WHERE request_key=?
AND NOT EXISTS(SELECT 1 FROM releases WHERE request_key=?)
AND NOT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)
AND NOT EXISTS(SELECT 1 FROM retirement_intents WHERE request_key=?)
AND NOT EXISTS(SELECT 1 FROM native_retirement_intents WHERE permit_id=?)
AND NOT EXISTS(SELECT 1 FROM audit WHERE kind='deleting_marked' AND request_key=?)`,
		scope.RequestKey, scope.RequestKey, scope.RequestKey, scope.RequestKey, scope.PermitID, scope.RequestKey).
		Scan(&p.Charge.Key, &p.Charge.Pool, &p.Charge.Host, &p.Charge.Resources.CPU, &p.Charge.Resources.RAM, &p.Charge.Resources.Disk, &p.Charge.Resources.Runners, &p.ChargeState, &p.ChargeCreatedAt) != nil ||
		p.Charge != (Request{Key: scope.RequestKey, Pool: env.Pool, Host: env.Host, Resources: env.Resources}) ||
		(p.ChargeState != "creating" && p.ChargeState != "idle" && p.ChargeState != "running") {
		return refuse()
	}
	chargeTime, err := time.Parse(time.RFC3339Nano, p.ChargeCreatedAt)
	if err != nil || chargeTime.IsZero() || chargeTime.UTC().Format(time.RFC3339Nano) != p.ChargeCreatedAt {
		return refuse()
	}
	// Refuse ambiguous original confirmation history, including repeated events.
	var confirmations int
	if q(`SELECT COUNT(*),COALESCE(MAX(sequence),0) FROM audit
WHERE kind='dispatch_confirmed' AND request_key=?`, scope.RequestKey).Scan(&confirmations, &p.ConfirmationSequence) != nil ||
		confirmations != 1 || p.ConfirmationSequence <= 0 {
		return refuse()
	}
	var rawOrigin string
	if q("SELECT payload FROM stock_provider_origins WHERE request_key=? AND length(CAST(payload AS BLOB))<=4096", scope.RequestKey).Scan(&rawOrigin) != nil ||
		q("SELECT payload_hash FROM native_runner_bindings WHERE permit_id=?", scope.PermitID).Scan(&p.Runner) != nil ||
		q("SELECT payload_hash FROM native_bootstrap_receipts WHERE permit_id=? AND outcome='verified'", scope.PermitID).Scan(&p.Bootstrap) != nil {
		return refuse()
	}
	origin := sha256.Sum256([]byte(rawOrigin))
	p.Origin = hex.EncodeToString(origin[:])

	// Reuse the receipts already validated by originalStockCreate in this same
	// snapshot; commit their exact canonical hashes, not just a mutable name.
	operationHashes := func(step, id string, accepted, successful *string) bool {
		return q(`SELECT a.payload_hash,b.payload_hash
FROM native_operation_intents i
JOIN native_operation_receipts a ON a.claim_id=i.claim_id AND a.kind='accepted'
JOIN native_operation_receipts b ON b.claim_id=i.claim_id AND b.kind='succeeded'
WHERE i.permit_id=? AND i.step=? AND a.operation_id=? AND b.operation_id=?
AND NOT EXISTS(SELECT 1 FROM native_operation_receipts r WHERE r.claim_id=i.claim_id AND r.kind IN ('failed','unknown'))`,
			scope.PermitID, step, id, id).Scan(accepted, successful) == nil
	}
	if !operationHashes(NativeCreateStopped, p.Original.CreateOperationID, &p.CreateAccepted, &p.CreateSucceeded) ||
		!operationHashes(NativeStart, p.Original.StartOperationID, &p.StartAccepted, &p.StartSucceeded) {
		return refuse()
	}
	for _, h := range []string{p.Envelope, p.Origin, p.Runner, p.Bootstrap, p.CreateAccepted, p.CreateSucceeded, p.StartAccepted, p.StartSucceeded} {
		if !bindingFingerprint(h) {
			return refuse()
		}
	}
	return p, nil
}
