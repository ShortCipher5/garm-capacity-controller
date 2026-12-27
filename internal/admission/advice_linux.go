package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// AdviceRecord is a decision about evidence. It has no policy mutation fields.
type AdviceRecord struct {
	Key         string    `json:"key"`
	Evidence    string    `json:"evidence"`
	Revision    string    `json:"revision"`
	Expected    string    `json:"expected_document"`
	Repository  string    `json:"repository"`
	Field       string    `json:"field"`
	Baseline    int64     `json:"baseline_seconds"`
	Samples     int       `json:"samples"`
	Gain        int64     `json:"predicted_seconds"`
	Action      string    `json:"action"`
	Owner       string    `json:"owner,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Operation   string    `json:"operation"`
	At          time.Time `json:"at"`
	Snooze      time.Time `json:"snooze_until,omitzero"`
	Actual      *int64    `json:"actual_p95_seconds,omitempty"`
	Eligible    int       `json:"eligible"`
	Confounders []string  `json:"confounders,omitempty"`
}

func (s *SQLiteStore) AdviceHistory(ctx context.Context, keys []string) ([]AdviceRecord, error) {
	var out []AdviceRecord
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		exists, e := operatorJournal.check(tx, false)
		if e != nil || !exists {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT document FROM operator_journal WHERE kind='advice' ORDER BY seq DESC LIMIT 128")
		if e != nil {
			return e
		}
		defer rows.Close()
		seen := map[string]bool{}
		for rows.Next() {
			var b []byte
			var r AdviceRecord
			if rows.Scan(&b) != nil || json.Unmarshal(b, &r) != nil {
				return ErrDenied
			}
			if !seen[r.Key] {
				out = append(out, r)
				seen[r.Key] = true
			}
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		// A busy operator log must not resurrect an older dismissal.
		for _, k := range keys {
			if seen[k] {
				continue
			}
			var b []byte
			var r AdviceRecord
			e = tx.QueryRowContext(ctx, "SELECT document FROM operator_journal WHERE kind='advice' AND scope='worklist' AND subject=? ORDER BY seq DESC LIMIT 1", k).Scan(&b)
			if e == sql.ErrNoRows {
				continue
			}
			if e != nil || json.Unmarshal(b, &r) != nil || r.Key != k {
				return ErrDenied
			}
			out = append(out, r)
		}
		return nil
	})
	return out, e
}
func (s *SQLiteStore) RecordAdvice(ctx context.Context, gen uint64, actor string, head int64, expires time.Time, r AdviceRecord) error {
	env := Tier1WriterEnvelope{Generation: gen, Role: Tier1RoleOperator, CallerFingerprint: actor, OperationID: r.Operation, OpKind: "advice", RequestDigest: fleetHash(r), RequireSequence: true, ExpectedSequence: head}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		if !now.Before(expires) || now.Before(r.At) || !nonZeroDigest(r.Key) || !nonZeroDigest(r.Evidence) {
			return nil, ErrBrokerConflict
		}
		_, err := appendOperator(tx, now, gen, r.Operation, actor, "advice", "worklist", r.Key, r)
		return []byte("{}"), err
	})
	return e
}
