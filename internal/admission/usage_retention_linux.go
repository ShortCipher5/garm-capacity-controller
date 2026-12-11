package admission

import (
	"context"
	"database/sql"
	"time"
)

const usagePruneBatch = 5000

// PruneUsageSamples removes one bounded batch of expired monitoring rows.
// Using the same timestamp ordering as usage reads preserves subsecond
// boundaries. No admission records, policy, or audit history are changed.
func (s *SQLiteStore) PruneUsageSamples(ctx context.Context, cutoff time.Time) (bool, error) {
	if cutoff.IsZero() {
		return false, ErrDenied
	}
	var removed int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec(`DELETE FROM usage_samples WHERE rowid IN (
			SELECT rowid FROM usage_samples WHERE `+sqliteUsageTimeKey+` < replace(?,'Z','!') LIMIT ?
		)`, cutoff.UTC().Format(time.RFC3339Nano), usagePruneBatch)
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		return err
	})
	return removed == usagePruneBatch && err == nil, err
}
