//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"hash"
	"strings"
	"time"
)

const (
	Tier1WriterHistoryPartVersion = "garm-tier1-writer-history-part/v1"
	tier1HistoryPartMaxRows       = 250000
	tier1HistoryPartMaxValueBytes = 1 << 20
	tier1HistoryPartMaxBytes      = 64 << 20
	tier1HistoryPartMaxColumns    = 64
)

var errTier1WriterHistoryPart = errors.New("active Tier 1 writer history part unavailable")

// Tier1WriterHistoryPart measures a versioned subset of an active ledger in
// one committed read view. It does not prove freshness, an independent writer
// feed, restore exclusion, owner-process/physical state or launch authority.
// Other tables, SQLite internal state and non-ledger history are not measured.
// In particular WriterGeneration is not a monotonic history cursor. Do not
// use this type as an activation, resume, release, or custodian decision.
type Tier1WriterHistoryPart struct {
	lineageID, activationHash, authorityID string
	writerGeneration                       uint64
	digest                                 [sha256.Size]byte
}

func (p Tier1WriterHistoryPart) LineageID() string         { return p.lineageID }
func (p Tier1WriterHistoryPart) ActivationHash() string    { return p.activationHash }
func (p Tier1WriterHistoryPart) AuthorityID() string       { return p.authorityID }
func (p Tier1WriterHistoryPart) WriterGeneration() uint64  { return p.writerGeneration }
func (p Tier1WriterHistoryPart) Digest() [sha256.Size]byte { return p.digest }

type tier1HistoryTable struct{ name, by string }

// Exact v1 ordered projection, NOT a claim of schema-wide completeness.
// Includes the authority and logged fence/operation outcomes, grant and
// allocation rows, and selected native/guarded admission and release evidence.
// The key order is a fixed unique key of each table, never SQLite rowid or an
// allocator sequence alone. An across-version expansion needs a new domain.
var tier1HistoryPartTables = [...]tier1HistoryTable{
	{"ledger_lineage", "id"},
	{"tier1_active_activations", "id"},
	{"tier1_writer_authority", "id"},
	{"tier1_writer_handovers", "next_generation"},
	{"tier1_writer_operations", "operation_id"},
	{"audit", "sequence"},
	{"metadata", "id"},
	{"broker_policy", "id"},
	{"broker_group_policy", "id"},
	{"broker_pool_profiles", "record_sequence"},
	{"broker_grant_batches", "batch_id"},
	{"broker_grants", "grant_id"},
	{"reservations", "request_key"},
	{"inventory", "host,resource_id"},
	{"execution_plans", "request_key"},
	{"dispatches", "reservation_key"},
	{"releases", "sequence"},
	{"tier1_active_releases", "handle"},
	{"native_domain_bindings", "domain_id"},
	{"guarded_native_owner_epochs", "domain_binding_sequence"},
	{"guarded_stock_create_intents", "request_key"},
	{"guarded_stock_physical_bindings", "handle"},
	{"offline_stock_create_handles", "handle"},
	{"offline_native_identities", "permit_id"},
	{"offline_stock_identity_receipts", "handle"},
	{"native_executions", "permit_id"},
	{"native_execution_consumptions", "permit_id"},
	{"native_operation_intents", "permit_id,step"},
	{"native_operation_receipts", "claim_id,kind"},
	{"native_root_fences", "permit_id"},
	{"native_retirement_intents", "permit_id"},
	{"native_retirement_claims", "claim_id"},
	{"native_retirement_receipts", "claim_id,kind"},
}

// ReadTier1WriterHistoryPart never writes the ledger, signs or chooses an
// expected checkpoint. It accepts only an already-bound activated v33 writer
// handle (fenced authority can still be measured). Physical read-only SQL,
// current lineage and one WAL-visible snapshot come from readTransaction.
func (s *SQLiteStore) ReadTier1WriterHistoryPart(ctx context.Context) (Tier1WriterHistoryPart, error) {
	if ctx == nil || ctx.Err() != nil || !s.ActiveTier1WriterBound() || !nonZeroDigest(s.WriterAuthorityID()) {
		return Tier1WriterHistoryPart{}, errTier1WriterHistoryPart
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result Tier1WriterHistoryPart
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil {
			return err
		}
		result = Tier1WriterHistoryPart{
			lineageID: act.Spec.LineageID, activationHash: act.PayloadHash,
			authorityID: auth.AuthorityID, writerGeneration: auth.Generation,
		}
		h := sha256.New()
		for _, value := range []string{Tier1WriterHistoryPartVersion, result.lineageID, result.activationHash, result.authorityID} {
			tier1HistoryFrame(h, []byte(value))
		}
		budget := tier1HistoryBudget{rows: tier1HistoryPartMaxRows, bytes: tier1HistoryPartMaxBytes}
		for _, table := range tier1HistoryPartTables {
			if err := hashTier1HistoryTable(ctx, tx, h, table, &budget); err != nil {
				return err
			}
		}
		copy(result.digest[:], h.Sum(nil))
		return nil
	})
	if err != nil || ctx.Err() != nil || s.runtimePathCheck() != nil {
		return Tier1WriterHistoryPart{}, errTier1WriterHistoryPart
	}
	return result, nil
}

// Length framing follows the earlier guarded controller witness design;
// typed values here avoid fmt-based aliases between text/blob/int/NULL.
func tier1HistoryFrame(h hash.Hash, v []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(v)))
	_, _ = h.Write(n[:])
	_, _ = h.Write(v)
}

type tier1HistoryBudget struct{ rows, bytes int }

func tier1HistoryColumn(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func hashTier1HistoryTable(ctx context.Context, tx *sql.Tx, h hash.Hash, table tier1HistoryTable, budget *tier1HistoryBudget) error {
	// Table names and ordering expressions come exclusively from the fixed
	// manifest above. Inspect columns without fetching values, then bound
	// the size of each result field before the Go SQLite driver copies it.
	meta, err := tx.QueryContext(ctx, "SELECT * FROM main."+table.name+" LIMIT 0")
	if err != nil {
		return err
	}
	cols, err := meta.Columns()
	if closeErr := meta.Close(); err != nil || closeErr != nil || len(cols) == 0 || len(cols) > tier1HistoryPartMaxColumns {
		return errTier1WriterHistoryPart
	}
	tier1HistoryFrame(h, []byte(table.name))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(cols)))
	tier1HistoryFrame(h, size[:])
	project := make([]string, len(cols))
	args := make([]any, 0, len(cols)+1)
	for i, col := range cols {
		if !tier1HistoryColumn(col) {
			return errTier1WriterHistoryPart
		}
		tier1HistoryFrame(h, []byte(col))
		// REAL (the 1.0 sentinel) and any unsupported native type are
		// refused below. Do not turn an oversize column into an accepted NULL.
		id := `"` + col + `"`
		project[i] = "CASE WHEN length(CAST(" + id + " AS BLOB))>? THEN 1.0 ELSE " + id + " END"
		args = append(args, tier1HistoryPartMaxValueBytes)
	}
	args = append(args, budget.rows+1)
	rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(project, ",")+" FROM main."+table.name+" ORDER BY "+table.by+" LIMIT ?", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	values := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range values {
		ptrs[i] = &values[i]
	}
	for rows.Next() {
		if budget.rows == 0 || rows.Scan(ptrs...) != nil {
			return errTier1WriterHistoryPart
		}
		budget.rows--
		tier1HistoryFrame(h, []byte{1}) // row separator, never end marker
		for _, v := range values {
			if err := tier1HistoryValue(h, v, budget); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	tier1HistoryFrame(h, []byte{0}) // end of table, including an empty table
	return nil
}

func tier1HistoryValue(h hash.Hash, v any, budget *tier1HistoryBudget) error {
	var number [8]byte
	var payload []byte
	var tag byte
	switch value := v.(type) {
	case nil:
		tag = 0
	case int64:
		tag = 1
		binary.BigEndian.PutUint64(number[:], uint64(value))
		payload = number[:]
	case string:
		tag, payload = 2, []byte(value)
	case []byte:
		tag, payload = 3, value
	default:
		return errTier1WriterHistoryPart
	}
	if len(payload) > tier1HistoryPartMaxValueBytes || len(payload) > budget.bytes {
		return errTier1WriterHistoryPart
	}
	budget.bytes -= len(payload)
	tier1HistoryFrame(h, []byte{tag})
	tier1HistoryFrame(h, payload)
	return nil
}
