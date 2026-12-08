package admission

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"fmt"
)

// A newly generated daemon leaf is not a secret. It is a durable, immutable
// trust decision scoped to the exact deployment configuration/SSH host key.
// Recording it and finishing the successfully reviewed installation are atomic.
func (s *SQLiteStore) FinishIncusSetupAnchor(ctx context.Context, target, digest, binding string, der []byte) error {
	return s.finishIncusSetupAnchor(ctx, target, digest, binding, der, nil)
}

// FinishIncusSetupAnchorGuarded rolls back trust publication when the current
// independently held setup authorization withdraws during the transaction.
func (s *SQLiteStore) FinishIncusSetupAnchorGuarded(ctx context.Context, target, digest, binding string, der []byte, authorized func(context.Context) bool) error {
	if authorized == nil {
		return ErrDenied
	}
	return s.finishIncusSetupAnchor(ctx, target, digest, binding, der, authorized)
}

func (s *SQLiteStore) finishIncusSetupAnchor(ctx context.Context, target, digest, binding string, der []byte, authorized func(context.Context) bool) error {
	if !ValidOnboardingProfileID(target) || !anchorDigest(digest) || !anchorDigest(binding) || len(der) == 0 || len(der) > 8192 {
		return ErrDenied
	}
	if _, e := x509.ParseCertificate(der); e != nil {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if authorized != nil && !authorized(ctx) {
			return ErrDenied
		}
		r, e := tx.ExecContext(ctx, "UPDATE incus_setup_v1 SET status='verified' WHERE target=? AND digest=? AND status='unknown'", target, digest)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e != nil || n != 1 {
			return ErrDenied
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO incus_setup_anchors_v1(target,binding,der) VALUES(?,?,?)", target, binding, der); e != nil {
			return ErrDenied
		}
		if e := sqliteAudit(tx, "incus_setup_completed", fmt.Sprintf("target=%s digest=%s outcome=verified daemon_leaf_sha256=%x", target, digest, sha256.Sum256(der)), s.now()); e != nil {
			return e
		}
		if authorized != nil && !authorized(ctx) {
			return ErrDenied
		}
		return nil
	})
}
func anchorDigest(s string) bool {
	v, e := hex.DecodeString(s)
	return e == nil && len(v) == 32 && hex.EncodeToString(v) == s
}
func (s *SQLiteStore) IncusSetupAnchor(ctx context.Context, target, binding string) ([]byte, error) {
	if !ValidOnboardingProfileID(target) || !anchorDigest(binding) {
		return nil, ErrDenied
	}
	var der []byte
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT der FROM incus_setup_anchors_v1 WHERE target=? AND binding=? AND length(der) BETWEEN 1 AND 8192", target, binding).Scan(&der)
	})
	if e != nil {
		return nil, ErrDenied
	}
	return der, nil
}
