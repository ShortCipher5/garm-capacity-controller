//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

// Guided onboarding is an additive feature of the ordinary administrative
// database. Its separately journaled schema must not advance or reinterpret
// the sealed Tier 1 active writer's user_version.
const guidedOnboardingSchemaVersion = 1

func guidedOnboardingSchema() (string, string) {
	ddl := ConnectedEnrollmentMigrationSQL() + "\n" + Tier2DormantPoolLinkSchema
	sum := sha256.Sum256([]byte(ddl))
	return ddl, hex.EncodeToString(sum[:])
}

func guidedOnboardingState(ctx context.Context, tx *sql.Tx, digest string) (bool, error) {
	var exists int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='onboarding_guided_schema'").Scan(&exists); err != nil {
		return false, err
	}
	if exists == 0 {
		var partial int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'
 AND name IN ('onboarding_connection_enrollments','onboarding_dormant_pool_links')`).Scan(&partial); err != nil || partial != 0 {
			return false, ErrDenied
		}
		return false, nil
	}
	var version int
	var stored string
	if err := tx.QueryRowContext(ctx, "SELECT version,sha256 FROM onboarding_guided_schema WHERE id=1").Scan(&version, &stored); err != nil ||
		version != guidedOnboardingSchemaVersion || stored != digest {
		return false, ErrDenied
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN
 ('onboarding_review_connection_identity','onboarding_connection_enrollments','onboarding_dormant_pool_links')`).Scan(&count); err != nil || count != 3 {
		return false, ErrDenied
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name IN
 ('onboarding_review_connection_identity_insert_scope','onboarding_review_connection_identity_immutable_update',
 'onboarding_review_connection_identity_immutable_delete','onboarding_enrollment_exact_review',
 'onboarding_enrollment_revocation_only','onboarding_enrollment_no_delete',
 'onboarding_dormant_pool_links_immutable','onboarding_dormant_pool_links_permanent')`).Scan(&count); err != nil || count != 8 {
		return false, ErrDenied
	}
	return true, nil
}

// GuidedOnboardingSchemaInstalled is a local schema observation, never host
// or workload authorization. Unknown/mismatched schema is an error, not false.
func (s *SQLiteStore) GuidedOnboardingSchemaInstalled(ctx context.Context) (bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() {
		return false, ErrDenied
	}
	_, digest := guidedOnboardingSchema()
	var ready bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		ready, err = guidedOnboardingState(ctx, tx, digest)
		return err
	})
	return ready, err
}

// InitializeGuidedOnboarding explicitly applies one versioned migration in
// a single ordinary-local transaction. It does not enroll any host or backfill
// a trusted identity from historic review, connection or pool rows.
func (s *SQLiteStore) InitializeGuidedOnboarding(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() {
		return ErrDenied
	}
	ddl, digest := guidedOnboardingSchema()
	return s.transaction(ctx, func(tx *sql.Tx) error {
		ready, err := guidedOnboardingState(ctx, tx, digest)
		if err != nil || ready {
			return err
		}
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			// A partial out-of-band installation must not be adopted.
			return errors.Join(ErrDenied, err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE onboarding_guided_schema (
 id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version>0),
 sha256 TEXT NOT NULL CHECK(length(sha256)=64)
 ) STRICT;`); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO onboarding_guided_schema VALUES(1,?,?)", guidedOnboardingSchemaVersion, digest)
		return err
	})
}
