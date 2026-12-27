package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type DiagnosticReceipt struct {
	Manifest  string `json:"manifest_sha256"`
	Bytes     int    `json:"bytes"`
	Selection string `json:"selection"`
}

func (s *SQLiteStore) AuditDiagnostic(ctx context.Context, generation uint64, head int64, actor, operation string, r DiagnosticReceipt) error {
	env := Tier1WriterEnvelope{Generation: generation, Role: Tier1RoleOperator, CallerFingerprint: actor, OperationID: operation, OpKind: "diagnostic_export", RequestDigest: fleetHash(r), ExpectedSequence: head, RequireSequence: true}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, _ Tier1ActivationRecord, _ Tier1WriterAuthorityState) ([]byte, error) {
		if _, e := appendOperator(tx, s.now(), generation, operation, actor, env.OpKind, "fleet", r.Manifest, r); e != nil {
			return nil, e
		}
		return json.Marshal(r)
	})
	return e
}

type DiagnosticEvent struct {
	At              time.Time
	Kind, Key, Host string
}

// Scan a bounded audit suffix. Never return SQL, free-form policy documents
// or unrelated identities. The caller aliases the original keys locally.
func (s *SQLiteStore) DiagnosticEvents(ctx context.Context) ([]DiagnosticEvent, bool, error) {
	var events []DiagnosticEvent
	var limited bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		rows, e := tx.QueryContext(ctx, `SELECT a.recorded_at,a.kind,a.request_key,coalesce(r.host,'') FROM
 (SELECT * FROM audit ORDER BY sequence DESC LIMIT 1025) a LEFT JOIN reservations r ON r.request_key=a.request_key ORDER BY a.sequence`)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var t string
			var row DiagnosticEvent
			if rows.Scan(&t, &row.Kind, &row.Key, &row.Host) != nil {
				return ErrConflict
			}
			row.At, e = time.Parse(time.RFC3339Nano, t)
			if e != nil {
				return e
			}
			switch row.Kind {
			case "advisory_broker_policy_replaced", "admin_policy_change", "reconciliation_started", "reconciliation_completed", "reconciliation_incarnation_conflict":
				row.Key = ""
			case "dir_allocation_bound_at_placement":
				row.Kind = "placement"
			case dirCreateClaimAudit:
				row.Kind = "create_authorized"
			case "dir_original_pre_start_observed":
				row.Kind = "created_observed"
			case dirStartClaimAudit:
				row.Kind = "start_authorized"
			case "dir_original_started_observed":
				row.Kind = "started_observed"
			case "dir_original_delete_claim_issued":
				row.Kind = "delete_authorized"
			case "dir_original_delete_observed":
				row.Kind = "delete_observed"
			case "dir_job_assigned":
				row.Kind = "assignment_observed"
			case "dir_job_completed":
				row.Kind = "completed"
			case dirReleaseAudit:
				row.Kind = "released"
			default:
				row.Kind = ""
			}
			events = append(events, row)
		}
		if len(events) > 1024 {
			events = events[1:]
			limited = true
		}
		return rows.Err()
	})
	return events, limited, err
}
