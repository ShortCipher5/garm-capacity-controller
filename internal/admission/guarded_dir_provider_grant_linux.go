//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
)

// ReadGuardedDirGrantLink is a candidate lookup. Placement rechecks the
// immutable link and consumes the grant under its admission transaction.
func (s *SQLiteStore) ReadGuardedDirGrantLink(ctx context.Context, grantID string) (string, string, error) {
	if !s.ActiveTier1WriterBound() || !nonZeroDigest(grantID) {
		return "", "", ErrGuardedDirLifecycle
	}
	var key, digest string
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT l.request_key,l.allocation_sha FROM guarded_dir_grant_links l
 JOIN broker_grants g ON g.grant_id=l.grant_id WHERE l.grant_id=? AND g.state='unused'`, grantID).Scan(&key, &digest)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrGuardedDirLifecycle
		}
		return err
	})
	if err != nil || !nonZeroDigest(key) || !nonZeroDigest(digest) {
		return "", "", ErrGuardedDirLifecycle
	}
	return key, digest, nil
}
